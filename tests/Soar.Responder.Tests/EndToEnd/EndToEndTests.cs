using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using Azure.Core.Pipeline;
using Azure.Monitor.Query;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Soar.Core.Approvals;
using Soar.Core.Audit;
using Soar.Core.Model;
using Soar.Core.Playbooks;
using Soar.Core.Reporting;
using Soar.Core.State;
using Soar.Core.Workflow;
using Soar.Responder.Intake;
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
                "softDelete carol@contoso.com,hannah.jarvis@contoso.com,preston.morales@contoso.com", "task look",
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
        Assert.Equal(expected.Count(IsUndoable), undo.Count);
    }

    /// <summary>
    /// The moment that's hardest to get right: Microsoft has done it and the kit doesn't know. Durable then runs the step
    /// again, and it finds the account disabled already. That's this run's own work, so it has to be reported and undoable.
    /// </summary>
    [Theory]
    [InlineData("identity-high", PlaybookTypes.RespondUser, "disable", ActionNames.DisableUser, true)]
    [InlineData("identity-high", PlaybookTypes.RespondUser, "disable", ActionNames.DisableUser, false)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, "isolate", ActionNames.IsolateDevice, true)]
    [InlineData("device-malware", PlaybookTypes.RespondDevice, "isolate", ActionNames.IsolateDevice, false)]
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
    public async Task Any_one_call_can_fail(string fixture, string playbook, HttpStatusCode status)
    {
        int calls;
        using (var world = new World(Trouble.None))
        {
            await world.PostAsync(fixture, playbook);
            await world.FinishedAsync();
            calls = world.Microsoft.Calls;
        }

        Assert.InRange(calls, 15, 200);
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
            Assert.True(undo.Count == world.Microsoft.Changes.Count(IsUndoable), $"Undo has {string.Join(", ", undo.Select(u => u.ActionName))}: {why}");
        });
    }

    /// <summary>An account somebody else disabled is never called the kit's work, or undo would switch it on again.</summary>
    [Fact]
    public async Task What_somebody_else_did_is_never_claimed()
    {
        var looked = 0;
        await Parallel.ForEachAsync(Enumerable.Range(0, 60), new ParallelOptions { MaxDegreeOfParallelism = 4 }, async (call, _) =>
        {
            using var world = new World(Trouble.None);
            world.Microsoft.Disabled[Kit.AliceId] = true;
            world.Microsoft.Fails = (call, HttpStatusCode.Unauthorized);
            await world.PostAsync("identity-high", PlaybookTypes.RespondUser);
            var run = Assert.Single(await world.FinishedAsync());

            Assert.DoesNotContain(run.Outcomes, o => o.Step.ActionName == ActionNames.DisableUser && o.Result.Status == ActionStatus.Succeeded);
            Assert.DoesNotContain(await world.Get<IActionHistory>().ListAsync(run.Input.Incident.IncidentArmId, default), r => r.ActionName == ActionNames.DisableUser);
            if (run.Outcomes.Any(o => o.Step.ActionName == ActionNames.DisableUser && o.Result.Status == ActionStatus.Failed))
            {
                Interlocked.Increment(ref looked);
            }
        });
        Assert.NotEqual(0, looked); // one of those was the look itself
    }

    private static bool IsUndoable(string change) => !change.StartsWith("revoke", StringComparison.Ordinal) && !change.StartsWith("task", StringComparison.Ordinal)
        && !change.StartsWith("run", StringComparison.Ordinal) && !change.StartsWith("collect", StringComparison.Ordinal);

    private sealed record Run(WorkflowInput Input, IReadOnlyList<StepOutcome> Outcomes);

    /// <summary>The Function app without the Functions host.</summary>
    private sealed class World : IOrchestrationGateway, IDisposable
    {
        private readonly ServiceProvider _services;
        private readonly ConcurrentDictionary<string, Lazy<Task<Run>>> _runs = new(StringComparer.Ordinal);

        public World(Trouble trouble, params string[] playbooks)
        {
            Microsoft = new FakeMicrosoft(trouble);
            var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Soar:Mode"] = "Enforce",
                ["Soar:TenantId"] = Kit.TenantId,
                ["Soar:Callers:AllowUnauthenticatedLocal"] = "true",
                ["Soar:ProtectedIdentities:GroupId"] = Kit.ProtectedGroupId,
                ["Soar:Approvals:ApproverGroupId"] = Kit.ApproverGroupId,
                ["Soar:Clients:SentinelWorkspaceId"] = "99999999-8888-7777-6666-555555555555",
                ["Soar:Clients:ApprovalWorkflowUrl"] = "https://approval.logic.example/",
                ["Soar:Clients:PostCardWorkflowUrl"] = "https://post.logic.example/",
            }).Build();
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddSingleton<IConfiguration>(configuration);
            services.AddSingleton<IHostEnvironment>(new Development());
            ResponderHost.ConfigureServices(services, configuration, new Development());
            services.ConfigureHttpClientDefaults(b => b.ConfigurePrimaryHttpMessageHandler(() => Microsoft));
            services.Replace(ServiceDescriptor.Singleton<global::Azure.Core.TokenCredential>(Microsoft.Credential));
            services.Replace(ServiceDescriptor.Singleton(new LogsQueryClient(Microsoft.Credential, new LogsQueryClientOptions { Transport = new HttpClientTransport(new HttpClient(Microsoft, disposeHandler: false)) })));
            services.Replace(ServiceDescriptor.Singleton<IPlaybookSource>(new StaticPlaybookSource(new PlaybookSet("0123456789abcdef",
                [.. playbooks.Select(p => PlaybookReader.Read(p)).Select(r => new ActivePlaybook(r.Playbook ?? throw new InvalidOperationException(string.Join('\n', r.Errors)), SoarMode.Enforce))], []))));
            services.AddSingleton(new InMemoryAuditSink());
            services.Replace(ServiceDescriptor.Singleton<IAuditSink>(sp => sp.GetRequiredService<InMemoryAuditSink>()));
            services.AddSingleton<IOrchestrationGateway>(this);
            services.AddTransient<IncidentIntake>();
            _services = services.BuildServiceProvider();
        }

        public FakeMicrosoft Microsoft { get; }

        public T Get<T>() where T : notnull => _services.GetRequiredService<T>();

        public Task<IntakeResult> PostAsync(string fixture, string playbook) =>
            Task.Run(() => Get<IncidentIntake>().AcceptIncidentAsync(null, playbook, Fixtures.Json(fixture), default));

        public async Task<List<Run>> FinishedAsync() => [.. await Task.WhenAll(_runs.Values.Select(r => r.Value)).WaitAsync(TimeSpan.FromSeconds(60))];

        public Task<bool> StartIfNewAsync(string instanceId, WorkflowInput input, CancellationToken ct, bool again = false)
        {
            var mine = new Lazy<Task<Run>>(() => Task.Run(async () => new Run(input, await IncidentWorkflow.RunAsync(Copy(input), instanceId, new Operations(this)))));
            var started = ReferenceEquals(_runs.GetOrAdd(instanceId, mine), mine);
            if (started)
            {
                _ = mine.Value;
            }

            return Task.FromResult(started);
        }

        public Task<bool> IsRunningAsync(string instanceId, CancellationToken ct) => Task.FromResult(_runs.ContainsKey(instanceId));
        public Task RaiseApprovalAsync(string instanceId, ApprovalDecision decision, CancellationToken ct) => throw new NotSupportedException();
        public void Dispose() => _services.Dispose();
    }

    /// <summary>What Durable does with an activity: its input and result go through JSON, and most are tried three times.</summary>
    private sealed class Operations(World world) : IWorkflowOperations
    {
        private string? _card;

        private WorkflowServices Workflow => world.Get<WorkflowServices>();

        public Task<PlanResult> PlanAsync(WorkflowInput input) => Retry(() => Workflow.PlanAsync(Copy(input), default));

        /// <summary>When the app dies in the middle, Durable gives the step to the next one that starts.</summary>
        public async Task<ActionResult> RunStepAsync(RunStepInput input)
        {
            var died = world.Microsoft.Died.Task;
            var alive = !died.IsCompleted;
            var step = Workflow.RunStepAsync(Copy(input), default);
            return Copy(alive && await Task.WhenAny(step, died) == died ? await Workflow.RunStepAsync(Copy(input), default) : await step);
        }

        public Task RequestApprovalAsync(ApprovalRequest request)
        {
            _card = request.CardId;
            return Retry(async () =>
            {
                await Workflow.RequestApprovalAsync(Copy(request), default);
                return 0;
            });
        }

        // The approver says yes to every card, and Teams delivers the answer twice.
        public Task<ApprovalDecision?> WaitForApprovalAsync(TimeSpan timeout) => Task.FromResult<ApprovalDecision?>(new(true, Kit.ApproverUpn) { CardId = _card });
        public Task<ApprovalCheck> ValidateApprovalAsync(ValidateApprovalInput input) => Retry(() => world.Get<ApprovalValidator>().ValidateAsync(input.Decision, Copy(input).Steps, default));
        public Task AuditNotRunAsync(WriteBackInput input) => Retry(async () => { await Workflow.AuditNotRunAsync(Copy(input), default); return 0; });
        public Task WriteBackAsync(WriteBackInput input) => Retry(async () => { await Workflow.WriteBackAsync(Copy(input), default); return 0; });
        public Task<IReadOnlyList<ActionResult?>> ConfirmAsync(ConfirmInput input) => Retry(() => Workflow.ConfirmAsync(Copy(input), default));
        public Task WriteConfirmationAsync(WriteBackInput input) => Retry(async () => { await Workflow.WriteConfirmationAsync(Copy(input), default); return 0; });
        public Task DelayAsync(TimeSpan delay) => Task.Delay(5);
        public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;

        private static async Task<T> Retry<T>(Func<Task<T>> run)
        {
            for (var attempt = 1; ; attempt++)
            {
                try
                {
                    return Copy(await run());
                }
                catch (Exception) when (attempt < 3)
                {
                }
            }
        }
    }

    private static T Copy<T>(T value) => JsonSerializer.Deserialize<T>(JsonSerializer.Serialize(value))!;

    private sealed class Development : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Development;
        public string ApplicationName { get; set; } = "Soar.Responder";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
