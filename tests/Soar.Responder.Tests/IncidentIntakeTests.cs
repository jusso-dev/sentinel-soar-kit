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

        public Task<bool> StartIfNewAsync(string instanceId, WorkflowInput input, CancellationToken ct)
        {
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

    private IncidentIntake Intake => new(new CallerAuthorizer(_kit.Options), _gateway, _kit.Options, new Env(_environment), NullLogger<IncidentIntake>.Instance);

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
}
