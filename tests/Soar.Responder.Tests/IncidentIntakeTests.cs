using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.DurableTask.Client;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Soar.Core.Approvals;
using Soar.Core.Model;
using Soar.Core.Options;
using Soar.Core.Playbooks;
using Soar.Core.Security;
using Soar.Core.State;
using Soar.Core.Workflow;
using Soar.Responder.Intake;
using Soar.Responder.Triggers;
using Soar.Testing;

namespace Soar.Responder.Tests;

public class IncidentIntakeTests
{
    private readonly Kit _kit = new();
    private readonly FakeGateway _gateway = new();
    private string _environment = Environments.Production;

    private sealed class FakeGateway : IOrchestrationGateway
    {
        public Dictionary<string, WorkflowInput> Started { get; } = [];
        public HashSet<string> Running { get; } = [];
        public List<(string Id, ApprovalDecision Decision)> Raised { get; } = [];

        public List<string> Again { get; } = [];
        public bool Fail { get; set; }

        public Task<bool> StartIfNewAsync(string instanceId, WorkflowInput input, CancellationToken ct, bool again = false)
        {
            if (again)
            {
                Again.Add(instanceId);
            }

            if (Fail)
            {
                throw new HttpRequestException("storage is down");
            }

            if (!Started.TryAdd(instanceId, input))
            {
                return Task.FromResult(false);
            }

            Running.Add(instanceId);
            return Task.FromResult(true);
        }

        public Task<bool> IsRunningAsync(string instanceId, CancellationToken ct) => Task.FromResult(Running.Contains(instanceId));

        public Task RaiseApprovalAsync(string instanceId, ApprovalDecision decision, CancellationToken ct)
        {
            Raised.Add((instanceId, decision));
            return Task.CompletedTask;
        }
    }

    private sealed class Env(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;
        public string ApplicationName { get; set; } = "Soar.Responder";
        public string ContentRootPath { get; set; } = "/";
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    private IncidentIntake Intake => new(new CallerAuthorizer(_kit.Options), _gateway, _kit.JsonPlaybooks, _kit.Ledger, _kit.Options, new Env(_environment), NullLogger<IncidentIntake>.Instance);

    private static string Valid => Principals.LogicApp();

    [Fact]
    public async Task Valid_call_starts_one_orchestration_and_returns_202()
    {
        var result = await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondUser, Fixtures.Json("identity-high"), default);

        Assert.Equal(202, result.StatusCode);
        var (id, input) = Assert.Single(_gateway.Started);
        Assert.Equal(result.InstanceId, id);
        Assert.Equal(PlaybookTypes.RespondUser, input.Playbook);
        Assert.Equal(result.CorrelationId, input.CorrelationId);
        Assert.Equal(Kit.AliceId, Assert.Single(input.Incident.Accounts).ObjectId);
    }

    [Fact]
    public async Task Repeat_call_for_same_incident_and_playbook_is_accepted_but_not_restarted()
    {
        await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondUser, Fixtures.Json("identity-high"), default);
        var second = await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondUser, Fixtures.Json("identity-high"), default);
        var otherPlaybook = await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.Notify, Fixtures.Json("identity-high"), default);

        Assert.Equal(202, second.StatusCode);
        Assert.Null(second.CorrelationId);
        Assert.Equal(202, otherPlaybook.StatusCode);
        Assert.Equal(2, _gateway.Started.Count);
    }

    [Fact]
    public async Task No_principal_is_401_and_bad_principal_is_403()
    {
        Assert.Equal(401, (await Intake.AcceptIncidentAsync(null, PlaybookTypes.RespondUser, Fixtures.Json("identity-high"), default)).StatusCode);
        var wrongApp = Principals.Encode(("tid", Kit.TenantId), ("azp", Guid.NewGuid().ToString()), ("roles", "Responder.Invoke"));
        Assert.Equal(403, (await Intake.AcceptIncidentAsync(wrongApp, PlaybookTypes.RespondUser, Fixtures.Json("identity-high"), default)).StatusCode);
        Assert.Empty(_gateway.Started);
    }

    [Theory]
    [InlineData("inbox-rule", PlaybookTypes.RespondInboxRule)]
    [InlineData("oauth-consent", PlaybookTypes.RespondOAuthConsent)]
    [InlineData("breakglass-signin", PlaybookTypes.Notify)]
    public async Task New_playbook_types_are_accepted(string fixture, string playbook) =>
        Assert.Equal(202, (await Intake.AcceptIncidentAsync(Valid, playbook, Fixtures.Json(fixture), default)).StatusCode);

    [Fact]
    public async Task Unknown_playbook_is_404()
    {
        var result = await Intake.AcceptIncidentAsync(Valid, "../admin", Fixtures.Json("identity-high"), default);
        Assert.Equal(404, result.StatusCode);
        Assert.Empty(_gateway.Started);
    }

    [Theory]
    [InlineData("")]
    [InlineData("{}")]
    [InlineData("not json")]
    public async Task Invalid_payload_is_400(string body) =>
        Assert.Equal(400, (await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondUser, body, default)).StatusCode);

    [Fact]
    public async Task Oversized_payload_is_413() =>
        Assert.Equal(413, (await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondUser, new string(' ', IncidentIntake.MaxBodyBytes + 1), default)).StatusCode);

    [Fact]
    public async Task Local_bypass_only_works_in_development()
    {
        _kit.Config.Callers.AllowUnauthenticatedLocal = true;

        Assert.Equal(401, (await Intake.AcceptIncidentAsync(null, PlaybookTypes.Notify, Fixtures.Json("identity-high"), default)).StatusCode);

        _environment = Environments.Development;
        Assert.Equal(202, (await Intake.AcceptIncidentAsync(null, PlaybookTypes.Notify, Fixtures.Json("identity-high"), default)).StatusCode);
    }

    /// <summary>It needs nobody's name, and it approves nothing whatever else it says.</summary>
    [Fact]
    public async Task A_card_that_was_not_posted_is_passed_on_and_approves_nothing()
    {
        var started = await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondUser, Fixtures.Json("identity-high"), default);

        var result = await Intake.AcceptApprovalAsync(Valid, started.InstanceId!, new(true, Kit.ApproverUpn) { NotPosted = true, CardId = "1.1" }, default);

        Assert.Equal(202, result.StatusCode);
        Assert.Equal(new ApprovalDecision(false, "") { NotPosted = true, CardId = "1.1" }, Assert.Single(_gateway.Raised).Item2);
    }

    [Fact]
    public async Task Approval_is_forwarded_to_a_running_orchestration()
    {
        var started = await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondUser, Fixtures.Json("identity-high"), default);
        var decision = new ApprovalDecision(true, Kit.ApproverUpn);

        var result = await Intake.AcceptApprovalAsync(Valid, started.InstanceId!, decision, default);

        Assert.Equal(202, result.StatusCode);
        Assert.Equal((started.InstanceId!, decision), Assert.Single(_gateway.Raised));
    }

    [Fact]
    public async Task Approval_for_unknown_instance_is_404()
    {
        Assert.Equal(404, (await Intake.AcceptApprovalAsync(Valid, "respond-user-nope", new(true, Kit.ApproverUpn), default)).StatusCode);
        Assert.Empty(_gateway.Raised);
    }

    [Fact]
    public async Task Approval_without_a_responder_is_400() =>
        Assert.Equal(400, (await Intake.AcceptApprovalAsync(Valid, "x", new(true, ""), default)).StatusCode);

    [Fact]
    public async Task Approval_callback_requires_an_authorised_caller()
    {
        var started = await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondUser, Fixtures.Json("identity-high"), default);
        Assert.Equal(401, (await Intake.AcceptApprovalAsync(null, started.InstanceId!, new(true, Kit.ApproverUpn), default)).StatusCode);
        Assert.Empty(_gateway.Raised);
    }

    private const string Travel = """
        { "id": "travel", "name": "Travel", "description": "d", "owner": "o", "trigger": { "alertNameContains": ["travel"] }, "steps": [ { "do": "revoke-sessions" } ] }
        """;

    [Fact]
    public async Task Playbooks_route_starts_one_run_per_matching_playbook()
    {
        _kit.Use(Travel);
        _kit.Use(Travel.Replace("\"travel\", \"name\"", "\"travel-two\", \"name\"", StringComparison.Ordinal));
        _kit.Use(Travel.Replace("\"travel\", \"name\"", "\"phish\", \"name\"", StringComparison.Ordinal).Replace("[\"travel\"]", "[\"phish\"]", StringComparison.Ordinal));

        var result = await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondPlaybooks, Fixtures.Json("identity-high"), default);

        Assert.Equal((202, "Matched: travel, travel-two."), (result.StatusCode, result.Message));
        Assert.Equal(["travel", "travel-two"], _gateway.Started.Values.Select(i => i.Playbook).Order());

        // A Logic App retry doesn't start them again.
        await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondPlaybooks, Fixtures.Json("identity-high"), default);
        Assert.Equal(2, _gateway.Started.Count);
    }

    [Fact]
    public async Task Playbooks_route_accepts_an_incident_nothing_matches()
    {
        var result = await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondPlaybooks, Fixtures.Json("identity-high"), default);
        Assert.Equal(202, result.StatusCode);
        Assert.Empty(_gateway.Started);
    }

    /// <summary>Otherwise a refusal on a protected account would raise an incident that sets the playbook off again, for good.</summary>
    [Fact]
    public async Task Playbooks_never_run_on_incidents_the_kit_raised_about_itself()
    {
        _kit.Use(Travel.Replace("""{ "alertNameContains": ["travel"] }""", """{ "everyIncident": true }""", StringComparison.Ordinal));
        var own = Fixtures.Json("identity-high").Replace("\"labels\": []", "\"labels\": [ { \"labelName\": \"soar-audit\" } ]", StringComparison.Ordinal);
        Assert.Contains("soar-audit", own, StringComparison.Ordinal);

        Assert.Equal(202, (await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondPlaybooks, own, default)).StatusCode);
        Assert.Empty(_gateway.Started);
        await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondPlaybooks, Fixtures.Json("identity-high"), default);
        Assert.Single(_gateway.Started);
    }

    /// <summary>Defender moves tags to the incident it merges into, so the tag alone can't rule an incident out.</summary>
    [Fact]
    public async Task Playbooks_still_run_on_a_real_incident_that_an_audit_alert_was_merged_into()
    {
        _kit.Use(Travel.Replace("""{ "alertNameContains": ["travel"] }""", """{ "everyIncident": true }""", StringComparison.Ordinal));
        var merged = Tagged("soar-audit", "merged").Replace("\"alertDisplayName\": \"Malware was detected on a device\"", "\"alertDisplayName\": \"SOAR: automated action failed\"", StringComparison.Ordinal);

        await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondPlaybooks, merged, default);

        Assert.Equal([Token, Phish], Assert.Single(_gateway.Started).Value.AlertIds!);
    }

    private const string Token = "d0d0d0d0-1161-4000-8000-000000001161";
    private const string Malware = "d0d0d0d0-1162-4000-8000-000000001162";
    private const string Phish = "d0d0d0d0-1163-4000-8000-000000001163";

    private static string Tagged(string tag, string fixture = "identity-high")
    {
        var json = Fixtures.Json(fixture).Replace("\"labels\": []", $"\"labels\": [ {{ \"labelName\": \"{tag}\" }} ]", StringComparison.Ordinal);
        Assert.Contains(tag, json, StringComparison.Ordinal);
        return json;
    }

    /// <summary>The merged incident as it was before Defender added the others: these alerts only.</summary>
    private static string With(params string[] alerts)
    {
        var json = System.Text.Json.Nodes.JsonNode.Parse(Fixtures.Json("merged"))!;
        var properties = json["object"]!["properties"]!;
        var all = properties["alerts"]!.AsArray();
        foreach (var other in all.Where(a => !alerts.Contains((string)a!["properties"]!["systemAlertId"]!)).ToList())
        {
            all.Remove(other);
        }

        properties["additionalData"]!["alertsCount"] = alerts.Length;
        return json.ToJsonString();
    }

    private Task<IntakeResult> Send(string playbook, string body) => Intake.AcceptIncidentAsync(Valid, playbook, body, default);

    [Fact]
    public async Task An_alert_added_later_starts_a_run_for_that_alert_only()
    {
        await Send(PlaybookTypes.RespondUser, With(Token));
        Assert.Equal([Token], Assert.Single(_gateway.Started).Value.AlertIds!);

        // Malware isn't this playbook's business, so the update changes nothing for it.
        Assert.Equal("Already in progress or done.", (await Send(PlaybookTypes.RespondUser, With(Token, Malware))).Message);
        Assert.Single(_gateway.Started);

        // The device playbook hadn't run at all, and now it's needed.
        await Send(PlaybookTypes.RespondDevice, With(Token, Malware));
        Assert.Equal((false, Malware), (_gateway.Started.Last().Value.FollowUp, _gateway.Started.Last().Value.AlertIds!.Single()));

        // A second identity alert does concern the first one.
        var second = With(Token, Phish).Replace("Microsoft Defender for Office 365", "Microsoft Entra ID Protection", StringComparison.Ordinal);
        var result = await Send(PlaybookTypes.RespondUser, second);
        var input = _gateway.Started[result.InstanceId!];
        Assert.Equal(("Accepted.", true, Phish, result.InstanceId), (result.Message, input.FollowUp, input.AlertIds!.Single(), input.InstanceId));
        Assert.Equal(3, _gateway.Started.Count);
    }

    /// <summary>"Created" and "alert added" can arrive together. Both look before either has written anything.</summary>
    [Fact]
    public async Task Triggers_that_arrive_together_share_the_alerts_out()
    {
        var ledger = new Late(_kit.Ledger);
        IncidentIntake At(IAlertLedger l) => new(new CallerAuthorizer(_kit.Options), _gateway, _kit.JsonPlaybooks, l, _kit.Options, new Env(_environment), NullLogger<IncidentIntake>.Instance);
        await At(_kit.Ledger).AcceptIncidentAsync(Valid, PlaybookTypes.RespondIoc, Fixtures.Json("identity-high"), default);
        var first = Assert.Single(_gateway.Started).Value;

        await At(ledger).AcceptIncidentAsync(Valid, PlaybookTypes.RespondIoc, Fixtures.Json("identity-high"), default);
        Assert.Single(_gateway.Started);
        Assert.NotEmpty(first.AlertIds!);
    }

    /// <summary>A ledger whose reads are from before the other trigger wrote.</summary>
    private sealed class Late(IAlertLedger inner) : IAlertLedger
    {
        public Task<IReadOnlyList<HandledAlert>> FindAsync(IReadOnlyCollection<string> alertIds, CancellationToken ct) => Task.FromResult<IReadOnlyList<HandledAlert>>([]);
        public Task<IReadOnlyList<HandledAlert>> ClaimAsync(IReadOnlyCollection<HandledAlert> alerts, CancellationToken ct) => inner.ClaimAsync(alerts, ct);
        public Task AddAsync(IReadOnlyCollection<HandledAlert> alerts, CancellationToken ct) => inner.AddAsync(alerts, ct);
        public Task<Lease?> TryAskAsync(string stepKey, Lease asking, DateTimeOffset now, CancellationToken ct) => inner.TryAskAsync(stepKey, asking, now, ct);
        public Task SetAskedAsync(string stepKey, Lease asked, CancellationToken ct) => inner.SetAskedAsync(stepKey, asked, ct);
        public Task ClearAskedAsync(string stepKey, string owner, CancellationToken ct) => inner.ClearAskedAsync(stepKey, owner, ct);
    }

    [Fact]
    public async Task Json_playbooks_run_again_only_for_new_matching_alerts()
    {
        _kit.Use(Travel.Replace("[\"travel\"]", "[\"token\", \"malicious url\"]", StringComparison.Ordinal));
        await Send(PlaybookTypes.RespondPlaybooks, With(Token));
        await Send(PlaybookTypes.RespondPlaybooks, With(Token, Malware));
        Assert.Single(_gateway.Started);

        await Send(PlaybookTypes.RespondPlaybooks, With(Token, Malware, Phish));
        await Send(PlaybookTypes.RespondPlaybooks, With(Token, Malware, Phish));
        Assert.Equal(2, _gateway.Started.Count);
        Assert.Equal([Phish], _gateway.Started.Values.Single(i => i.FollowUp).AlertIds!);
    }

    [Fact]
    public async Task Alerts_that_moved_here_in_a_merge_arent_handled_twice()
    {
        await Send(PlaybookTypes.RespondUser, With(Token).Replace("a1b2c3d4-0016", "a1b2c3d4-0017", StringComparison.Ordinal));
        await Send(PlaybookTypes.RespondUser, With(Token, Malware, Phish));
        Assert.Single(_gateway.Started);
    }

    [Theory]
    [InlineData(PlaybookTypes.RespondUser)]
    [InlineData(PlaybookTypes.RespondPlaybooks)]
    [InlineData(PlaybookTypes.Notify)]
    public async Task An_incident_merged_into_another_is_left_alone(string playbook)
    {
        _kit.Use(Travel);
        var result = await Send(playbook, Tagged("Redirected"));
        Assert.Equal(202, result.StatusCode);
        Assert.Contains("merged", result.Message, StringComparison.Ordinal);
        Assert.Empty(_gateway.Started);
    }

    [Fact]
    public async Task Undo_still_works_on_an_incident_that_was_merged_away()
    {
        Assert.Equal("Accepted.", (await Send(PlaybookTypes.RespondUndo, Tagged("Redirected"))).Message);
    }

    [Fact]
    public async Task An_alert_the_playbook_isnt_for_starts_nothing()
    {
        var body = Fixtures.Json("phish-malicious").Replace("Email messages containing malicious URL removed after delivery", "User restricted from sending email", StringComparison.Ordinal);
        var result = await Send(PlaybookTypes.RespondEmail, body);
        Assert.Equal(202, result.StatusCode);
        Assert.Contains("None of this incident's alerts", result.Message, StringComparison.Ordinal);
        Assert.Empty(_gateway.Started);
    }

    private static string IncidentSeverityOf(string body, string severity)
    {
        var json = System.Text.Json.Nodes.JsonNode.Parse(body)!;
        json["object"]!["properties"]!["severity"] = severity;
        return json.ToJsonString();
    }

    [Fact]
    public async Task Notify_runs_once_however_many_alerts_arrive()
    {
        await Send(PlaybookTypes.Notify, IncidentSeverityOf(With(Token), "Medium"));
        await Send(PlaybookTypes.Notify, IncidentSeverityOf(With(Token, Malware), "Medium"));
        Assert.Null(Assert.Single(_gateway.Started).Value.AlertIds);
    }

    [Fact]
    public async Task Notify_runs_once_more_when_the_incident_turns_high()
    {
        await Send(PlaybookTypes.Notify, IncidentSeverityOf(With(Token), "Medium"));
        await Send(PlaybookTypes.Notify, IncidentSeverityOf(With(Token), "High"));
        await Send(PlaybookTypes.Notify, IncidentSeverityOf(With(Token, Malware), "High"));

        Assert.Equal(2, _gateway.Started.Count);
        var again = _gateway.Started.Values.Single(i => i.FollowUp);
        Assert.Equal((PlaybookTypes.Notify, IncidentSeverity.High), (again.Playbook, again.Incident.Severity));
        Assert.Null(again.AlertIds);
    }

    /// <summary>The Logic App sends it again when this fails. The alert mustn't count as handled by a run that never began.</summary>
    [Fact]
    public async Task A_start_that_failed_is_tried_again()
    {
        _gateway.Fail = true;
        await Assert.ThrowsAsync<HttpRequestException>(() => Send(PlaybookTypes.RespondUser, With(Token)));
        Assert.Empty(_gateway.Started);

        _gateway.Fail = false;
        var result = await Send(PlaybookTypes.RespondUser, With(Token));
        Assert.Equal("Accepted.", result.Message);
        Assert.Equal([Token], Assert.Single(_gateway.Started).Value.AlertIds!);
        // Undo looks actions up by the correlation ID of the run that really did them.
        Assert.Contains(await _kit.Ledger.FindAsync([Token], default), h => h.CorrelationId == result.CorrelationId);
    }

    private sealed class Unavailable : Core.Playbooks.IPlaybookSource
    {
        public Task<Core.Playbooks.PlaybookSet> GetAsync(CancellationToken ct) => throw new Core.Playbooks.PlaybooksUnavailableException("storage is down");
    }

    [Fact]
    public async Task Playbooks_route_asks_for_a_retry_when_playbooks_cant_be_loaded()
    {
        var service = new Core.Playbooks.JsonPlaybookService(new Unavailable(), _kit.Enrichment, null!, _kit.Planner, _kit.History, _kit.Options, _kit.Time,
            NullLogger<Core.Playbooks.JsonPlaybookService>.Instance);
        var intake = new IncidentIntake(new CallerAuthorizer(_kit.Options), _gateway, service, _kit.Ledger, _kit.Options, new Env(_environment), NullLogger<IncidentIntake>.Instance);
        Assert.Equal(503, (await intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondPlaybooks, Fixtures.Json("identity-high"), default)).StatusCode);
    }

    [Theory]
    [InlineData("travel")]
    [InlineData("respond-everything")]
    public async Task A_json_playbook_cant_be_called_by_name_past_its_trigger(string route)
    {
        _kit.Use(Travel);
        Assert.Equal(404, (await Intake.AcceptIncidentAsync(Valid, route, Fixtures.Json("identity-high"), default)).StatusCode);
        Assert.Empty(_gateway.Started);
    }

    [Theory]
    [InlineData(PlaybookTypes.RespondPlaybooks)]
    [InlineData(PlaybookTypes.RespondUndo)]
    public async Task New_routes_check_the_caller_too(string route)
    {
        _kit.Use(Travel);
        Assert.Equal(401, (await Intake.AcceptIncidentAsync(null, route, Fixtures.Json("identity-high"), default)).StatusCode);
        Assert.Empty(_gateway.Started);
    }

    [Fact]
    public async Task Undo_can_be_run_again_after_it_finished()
    {
        var result = await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondUndo, Fixtures.Json("identity-high"), default);
        Assert.Equal(202, result.StatusCode);
        Assert.Equal(result.InstanceId, Assert.Single(_gateway.Again));
        await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondUser, Fixtures.Json("identity-high"), default);
        Assert.Single(_gateway.Again);
    }

    [Fact]
    public async Task Workspace_restriction_accepts_only_the_configured_workspace()
    {
        _kit.Config.Callers.AllowedWorkspaceResourceId =
            "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-sentinel";
        Assert.Equal(202, (await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondUser, Fixtures.Json("identity-high"), default)).StatusCode);

        var otherWorkspace = Fixtures.Json("identity-high").Replace("workspaces/law-sentinel", "workspaces/law-other", StringComparison.Ordinal);
        Assert.Equal(403, (await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondUser, otherWorkspace, default)).StatusCode);
        Assert.Equal(403, (await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondUndo, otherWorkspace, default)).StatusCode);
        Assert.Single(_gateway.Started);
    }

    [Fact]
    public async Task Malformed_configured_workspace_fails_closed()
    {
        _kit.Config.Callers.AllowedWorkspaceResourceId = "not-a-workspace";
        Assert.Equal(403, (await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondUser, Fixtures.Json("identity-high"), default)).StatusCode);
        Assert.Empty(_gateway.Started);
    }

    [Fact]
    public async Task Multi_byte_utf8_payload_over_byte_limit_is_413()
    {
        // Each U+2603 snowman is 1 UTF-16 char but 3 UTF-8 bytes.
        var body = new string('\u2603', (IncidentIntake.MaxBodyBytes / 3) + 1);
        Assert.True(body.Length < IncidentIntake.MaxBodyBytes);
        Assert.Equal(413, (await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondUser, body, default)).StatusCode);
    }

    [Fact]
    public async Task Request_body_reader_rejects_chunked_oversized_streams_without_content_length()
    {
        var context = new DefaultHttpContext();
        context.Request.Body = new MemoryStream(new byte[1025]);
        Assert.Null(context.Request.ContentLength);

        var (tooLarge, bytes) = await RequestBody.ReadBytesAsync(context.Request, 1024, default);
        Assert.True(tooLarge);
        Assert.Empty(bytes);
    }

    [Fact]
    public async Task Triggers_reject_unauthenticated_callers_before_reading_the_body_and_cap_chunked_bodies()
    {
        var services = new ServiceCollection()
            .AddSingleton<IOptionsMonitor<SoarOptions>>(_kit.Options)
            .AddSingleton<CallerAuthorizer>()
            .AddSingleton(_kit.JsonPlaybooks)
            .AddSingleton<IAlertLedger>(_kit.Ledger)
            .AddSingleton<IHostEnvironment>(new Env(Environments.Production))
            .AddSingleton<ILogger<IncidentIntake>>(NullLogger<IncidentIntake>.Instance)
            .BuildServiceProvider();
        var client = Substitute.For<DurableTaskClient>("test");

        var unauth = new DefaultHttpContext();
        unauth.Request.Body = new ThrowingStream();
        var incidentUnauth = Assert.IsType<ObjectResult>(await new IncidentHttpTrigger(services).Run(unauth.Request, PlaybookTypes.Notify, client));
        Assert.Equal(401, incidentUnauth.StatusCode);

        var approvalUnauth = Assert.IsType<ObjectResult>(await new ApprovalCallbackTrigger(services).Run(unauth.Request, "inst", client));
        Assert.Equal(401, approvalUnauth.StatusCode);

        var oversizedApproval = new DefaultHttpContext();
        oversizedApproval.Request.Headers[CallerAuthorizer.PrincipalHeader] = Valid;
        oversizedApproval.Request.Body = new MemoryStream(new byte[RequestBody.MaxApprovalBytes + 1]);
        var approval413 = Assert.IsType<StatusCodeResult>(await new ApprovalCallbackTrigger(services).Run(oversizedApproval.Request, "inst", client));
        Assert.Equal(413, approval413.StatusCode);
    }

    [Fact]
    public async Task Triggers_reject_duplicate_principal_headers_and_unauthenticated_callers_without_resolving_playbooks()
    {
        // Intentionally omit JsonPlaybookService and IAlertLedger to prove auth short-circuits before resolving intake deps.
        var minimalServices = new ServiceCollection()
            .AddSingleton<IOptionsMonitor<SoarOptions>>(_kit.Options)
            .AddSingleton<CallerAuthorizer>()
            .AddSingleton<IHostEnvironment>(new Env(Environments.Production))
            .AddSingleton<ILogger<IncidentIntake>>(NullLogger<IncidentIntake>.Instance)
            .BuildServiceProvider();
        var client = Substitute.For<DurableTaskClient>("test");

        var missing = new DefaultHttpContext();
        missing.Request.Body = new ThrowingStream();
        var inc401 = Assert.IsType<ObjectResult>(await new IncidentHttpTrigger(minimalServices).Run(missing.Request, PlaybookTypes.Notify, client));
        Assert.Equal(401, inc401.StatusCode);

        var dup = new DefaultHttpContext();
        dup.Request.Headers.Append(CallerAuthorizer.PrincipalHeader, Valid);
        dup.Request.Headers.Append(CallerAuthorizer.PrincipalHeader, Valid);
        dup.Request.Body = new ThrowingStream();
        var inc403 = Assert.IsType<ObjectResult>(await new IncidentHttpTrigger(minimalServices).Run(dup.Request, PlaybookTypes.Notify, client));
        Assert.Equal(403, inc403.StatusCode);

        var app403 = Assert.IsType<ObjectResult>(await new ApprovalCallbackTrigger(minimalServices).Run(dup.Request, "inst", client));
        Assert.Equal(403, app403.StatusCode);
    }

    [Fact]
    public async Task Request_body_reader_handles_content_length_fast_path_and_bounds()
    {
        var over = new DefaultHttpContext();
        over.Request.ContentLength = 1025;
        over.Request.Body = new ThrowingStream();
        var (tooLarge, bytes) = await RequestBody.ReadBytesAsync(over.Request, 1024, default);
        Assert.True(tooLarge);
        Assert.Empty(bytes);

        var withLen = new DefaultHttpContext();
        var payload = Encoding.UTF8.GetBytes("""{"ok":true}""");
        withLen.Request.ContentLength = payload.Length;
        withLen.Request.Body = new MemoryStream(payload);
        var (tooLarge2, read) = await RequestBody.ReadBytesAsync(withLen.Request, 1024, default);
        Assert.False(tooLarge2);
        Assert.Equal(payload, read);

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => RequestBody.ReadBytesAsync(withLen.Request, -1, default));
    }

    [Fact]
    public async Task Partial_claim_race_starts_follow_up_for_only_the_alerts_won()
    {
        IncidentIntake At(IAlertLedger l) => new(new CallerAuthorizer(_kit.Options), _gateway, _kit.JsonPlaybooks, l, _kit.Options, new Env(_environment), NullLogger<IncidentIntake>.Instance);

        // Trigger A claims Token first.
        await At(_kit.Ledger).AcceptIncidentAsync(Valid, PlaybookTypes.RespondIoc, With(Token), default);
        Assert.Single(_gateway.Started);

        // Trigger B arrives concurrently (saw an empty ledger on FindAsync) with both Token and Phish, winning only Phish.
        var result = await At(new Late(_kit.Ledger)).AcceptIncidentAsync(Valid, PlaybookTypes.RespondIoc, With(Token, Phish), default);
        Assert.Equal(202, result.StatusCode);
        Assert.Equal(2, _gateway.Started.Count);
        var followUp = _gateway.Started[result.InstanceId!];
        Assert.True(followUp.FollowUp);
        Assert.Equal([Phish], followUp.AlertIds!);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("bad/id")]
    [InlineData("bad\\id")]
    [InlineData("bad#id")]
    [InlineData("bad?id")]
    [InlineData("bad\nid")]
    public async Task Approval_rejects_malformed_or_table_unsafe_instance_ids(string badId)
    {
        var result = await Intake.AcceptApprovalAsync(Valid, badId, new(true, Kit.ApproverUpn), default);
        Assert.Equal(404, result.StatusCode);
        Assert.Empty(_gateway.Raised);
    }

    [Fact]
    public async Task Null_body_is_400_whitespace_principal_is_401_and_logged_app_id_is_sanitized()
    {
        Assert.Equal(400, (await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondUser, null!, default)).StatusCode);
        Assert.Equal(401, (await Intake.AcceptIncidentAsync("   ", PlaybookTypes.RespondUser, Fixtures.Json("identity-high"), default)).StatusCode);

        var logs = new List<string>();
        var logger = new ListLogger<IncidentIntake>(logs);
        var intake = new IncidentIntake(new CallerAuthorizer(_kit.Options), _gateway, _kit.JsonPlaybooks, _kit.Ledger, _kit.Options, new Env(_environment), logger);
        var noisyApp = Principals.Encode(("tid", Kit.TenantId), ("azp", "bad\r\napp-" + new string('x', 80)), ("roles", "Responder.Invoke"));
        var res = await intake.AcceptIncidentAsync(noisyApp, PlaybookTypes.RespondUser, Fixtures.Json("identity-high"), default);

        Assert.Equal(403, res.StatusCode);
        var line = Assert.Single(logs);
        Assert.DoesNotContain('\n', line);
        Assert.DoesNotContain('\r', line);
        Assert.Contains("...", line, StringComparison.Ordinal);
    }

    private sealed class ListLogger<T>(List<string> messages) : ILogger<T>
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            messages.Add(formatter(state, exception));
    }

    private sealed class ThrowingStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => throw new InvalidOperationException("Body must not be read before auth.");
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => throw new InvalidOperationException("Body must not be read before auth.");
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
