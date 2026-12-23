using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Soar.Core.Approvals;
using Soar.Core.Model;
using Soar.Core.Security;
using Soar.Core.Workflow;
using Soar.Responder.Intake;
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

        public Task<bool> StartIfNewAsync(string instanceId, WorkflowInput input, CancellationToken ct, bool again = false)
        {
            if (again)
            {
                Again.Add(instanceId);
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

    private IncidentIntake Intake => new(new CallerAuthorizer(_kit.Options), _gateway, _kit.JsonPlaybooks, _kit.Options, new Env(_environment), NullLogger<IncidentIntake>.Instance);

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
        { "id": "travel", "name": "Travel", "description": "d", "owner": "o", "trigger": { "titleContains": ["travel"] }, "steps": [ { "do": "revoke-sessions" } ] }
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
        _kit.Use(Travel.Replace("""{ "titleContains": ["travel"] }""", """{ "everyIncident": true }""", StringComparison.Ordinal));
        var own = Fixtures.Json("identity-high").Replace("\"labels\": []", "\"labels\": [ { \"labelName\": \"soar-audit\" } ]", StringComparison.Ordinal);
        Assert.Contains("soar-audit", own, StringComparison.Ordinal);

        Assert.Equal(202, (await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondPlaybooks, own, default)).StatusCode);
        Assert.Empty(_gateway.Started);
        await Intake.AcceptIncidentAsync(Valid, PlaybookTypes.RespondPlaybooks, Fixtures.Json("identity-high"), default);
        Assert.Single(_gateway.Started);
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
        var intake = new IncidentIntake(new CallerAuthorizer(_kit.Options), _gateway, service, _kit.Options, new Env(_environment), NullLogger<IncidentIntake>.Instance);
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
}
