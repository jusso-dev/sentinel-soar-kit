using System.Collections.Concurrent;
using System.Text.Json;
using System.Threading.Channels;
using Azure.Core.Pipeline;
using Azure.Monitor.Query;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Soar.Core.Approvals;
using Soar.Core.Audit;
using Soar.Core.Model;
using Soar.Core.Playbooks;
using Soar.Core.Reporting;
using Soar.Core.Workflow;
using Soar.Responder.Intake;
using Soar.Testing;

namespace Soar.Responder.Tests.EndToEnd;

internal sealed record Run(WorkflowInput Input, IReadOnlyList<StepOutcome> Outcomes);

/// <summary>The Function app without the Functions host.</summary>
internal sealed class World : IOrchestrationGateway, IDisposable
{
    public static T Copy<T>(T value) => JsonSerializer.Deserialize<T>(JsonSerializer.Serialize(value))!;

    public static bool IsUndoable(string change) => !change.StartsWith("revoke", StringComparison.Ordinal) && !change.StartsWith("task", StringComparison.Ordinal)
        && !change.StartsWith("run", StringComparison.Ordinal) && !change.StartsWith("collect", StringComparison.Ordinal) && !change.StartsWith("delete-rule", StringComparison.Ordinal);

    private readonly ServiceProvider _services;
    private readonly IConfigurationRoot _configuration;
    private readonly ConcurrentDictionary<string, Lazy<Task<Run>>> _runs = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Channel<ApprovalDecision>> _events = new(StringComparer.Ordinal);

    public World(Trouble trouble, params string[] playbooks)
        : this(trouble, null, playbooks)
    {
    }

    public World(Trouble trouble, IReadOnlyDictionary<string, string?>? configOverrides, params string[] playbooks)
    {
        Microsoft = new FakeMicrosoft(trouble);
        var settings = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase)
        {
            ["Soar:Mode"] = "Enforce",
            ["Soar:TenantId"] = Kit.TenantId,
            ["Soar:Callers:AllowUnauthenticatedLocal"] = "true",
            ["Soar:ProtectedIdentities:GroupId"] = Kit.ProtectedGroupId,
            ["Soar:Approvals:ApproverGroupId"] = Kit.ApproverGroupId,
            ["Soar:Clients:SentinelWorkspaceId"] = "99999999-8888-7777-6666-555555555555",
            ["Soar:Clients:ApprovalWorkflowUrl"] = "https://approval.logic.example/",
            ["Soar:Clients:PostCardWorkflowUrl"] = "https://post.logic.example/",
        };
        if (configOverrides is not null)
        {
            foreach (var (k, v) in configOverrides)
            {
                settings[k] = v;
            }
        }

        _configuration = new ConfigurationBuilder().Add(new MemoryConfigurationSource { InitialData = settings }).Build();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IConfiguration>(_configuration);
        services.AddSingleton<IHostEnvironment>(new Development());
        ResponderHost.ConfigureServices(services, _configuration, new Development());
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

    /// <summary>What everyone who gets an approval card answers. Null is no answer. Ignored when <see cref="InteractiveApprovals"/> is true.</summary>
    public ApprovalDecision? Answer { get; set; } = new(true, Kit.ApproverUpn);

    /// <summary>When true, approvals arrive through <see cref="PostApprovalAsync"/> (the real intake callback) instead of <see cref="Answer"/>.</summary>
    public bool InteractiveApprovals { get; set; }

    /// <summary>Short wait used for interactive approval timeouts so tests don't sleep for minutes.</summary>
    public TimeSpan InteractiveTimeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>Called as soon as an approval card has been requested (interactive mode).</summary>
    public Func<ApprovalRequest, Task>? OnApprovalRequested { get; set; }

    /// <summary>Changes a live setting and notifies <c>IOptionsMonitor&lt;SoarOptions&gt;</c>, like updating an Azure App Setting.</summary>
    public void SetSetting(string key, string? value)
    {
        _configuration[key] = value;
        _configuration.Reload();
    }

    public string? Incident { get; private set; }

    /// <summary>Runs one playbook to its end and gives what it changed.</summary>
    public async Task<IReadOnlyList<string>> RunAsync(string fixture, string playbook)
    {
        await PostAsync(fixture, playbook);
        Incident = Assert.Single(await FinishedAsync()).Input.Incident.IncidentArmId;
        return [.. Microsoft.Changes];
    }

    public async Task<Run> UndoAsync(string fixture)
    {
        await PostAsync(fixture, PlaybookTypes.RespondUndo);
        return Assert.Single(await FinishedAsync(), r => r.Input.Playbook == PlaybookTypes.RespondUndo);
    }

    public T Get<T>() where T : notnull => _services.GetRequiredService<T>();

    public Task<IntakeResult> PostAsync(string fixture, string playbook) =>
        PostJsonAsync(Fixtures.Json(fixture), playbook);

    public Task<IntakeResult> PostJsonAsync(string json, string playbook) =>
        Task.Run(() => Get<IncidentIntake>().AcceptIncidentAsync(null, playbook, json, default));

    public Task<IntakeResult> PostApprovalAsync(string instanceId, ApprovalDecision? decision) =>
        Get<IncidentIntake>().AcceptApprovalAsync(null, instanceId, decision, default);

    /// <summary>Every run but the ones of this playbook. For use while one of those is waiting.</summary>
    public async Task FinishedOtherThanAsync(string playbook) => await Task.WhenAll(_runs.Where(r => !r.Key.StartsWith(playbook + "-", StringComparison.Ordinal)).Select(r => r.Value.Value)).WaitAsync(TimeSpan.FromSeconds(60));

    public async Task<List<Run>> FinishedAsync() => [.. await Task.WhenAll(_runs.Values.Select(r => r.Value)).WaitAsync(TimeSpan.FromSeconds(60))];

    public Task<bool> StartIfNewAsync(string instanceId, WorkflowInput input, CancellationToken ct, bool again = false)
    {
        var mine = new Lazy<Task<Run>>(() => Task.Run(async () => new Run(input, await IncidentWorkflow.RunAsync(World.Copy(input), instanceId, new Operations(this, instanceId)))));
        // Undo can be run again once it has finished.
        var started = ReferenceEquals(_runs.AddOrUpdate(instanceId, mine, (_, old) => again && old.Value.IsCompleted ? mine : old), mine);
        if (started)
        {
            _events[instanceId] = Channel.CreateUnbounded<ApprovalDecision>();
            _ = mine.Value;
        }

        return Task.FromResult(started);
    }

    public Task<bool> IsRunningAsync(string instanceId, CancellationToken ct) =>
        Task.FromResult(_runs.TryGetValue(instanceId, out var run) && !run.Value.IsCompleted);

    public Task RaiseApprovalAsync(string instanceId, ApprovalDecision decision, CancellationToken ct)
    {
        var channel = _events.GetOrAdd(instanceId, _ => Channel.CreateUnbounded<ApprovalDecision>());
        channel.Writer.TryWrite(Copy(decision));
        return Task.CompletedTask;
    }

    internal async Task<ApprovalDecision?> WaitInteractiveAsync(string instanceId)
    {
        var channel = _events.GetOrAdd(instanceId, _ => Channel.CreateUnbounded<ApprovalDecision>());
        using var cts = new CancellationTokenSource(InteractiveTimeout);
        try
        {
            return await channel.Reader.ReadAsync(cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return null;
        }
    }

    public void Dispose()
    {
        Microsoft.Finish();
        _services.Dispose();
    }
}

/// <summary>What Durable does with an activity: its input and result go through JSON, and most are tried three times.</summary>
internal sealed class Operations(World world, string instanceId) : IWorkflowOperations
{
    private string? _card;

    private WorkflowServices Workflow => world.Get<WorkflowServices>();

    public Task<PlanResult> PlanAsync(WorkflowInput input) => Retry(() => Workflow.PlanAsync(World.Copy(input), default));

    /// <summary>When the app dies in the middle, Durable gives the step to the next one that starts.</summary>
    public async Task<ActionResult> RunStepAsync(RunStepInput input)
    {
        var died = world.Microsoft.Died.Task;
        var alive = !died.IsCompleted;
        var step = Workflow.RunStepAsync(World.Copy(input), default);
        return World.Copy(alive && await Task.WhenAny(step, died) == died ? await Workflow.RunStepAsync(World.Copy(input), default) : await step);
    }

    public async Task RequestApprovalAsync(ApprovalRequest request)
    {
        _card = request.CardId;
        await Retry(async () =>
        {
            await Workflow.RequestApprovalAsync(World.Copy(request), default);
            return 0;
        });
        if (world.OnApprovalRequested is { } hook)
        {
            await hook(request);
        }
    }

    public Task<ApprovalDecision?> WaitForApprovalAsync(TimeSpan timeout) =>
        world.InteractiveApprovals
            ? world.WaitInteractiveAsync(instanceId)
            : Task.FromResult(world.Answer is { } answer ? answer with { CardId = _card } : null);
    public Task<ApprovalCheck> ValidateApprovalAsync(ValidateApprovalInput input) => Retry(() => world.Get<ApprovalValidator>().ValidateAsync(input.Decision, World.Copy(input).Steps, default));
    public Task AuditNotRunAsync(WriteBackInput input) => Retry(async () => { await Workflow.AuditNotRunAsync(World.Copy(input), default); return 0; });
    public Task WriteBackAsync(WriteBackInput input) => Retry(async () => { await Workflow.WriteBackAsync(World.Copy(input), default); return 0; });
    public Task<IReadOnlyList<ActionResult?>> ConfirmAsync(ConfirmInput input) => Retry(() => Workflow.ConfirmAsync(World.Copy(input), default));
    public Task WriteConfirmationAsync(WriteBackInput input) => Retry(async () => { await Workflow.WriteConfirmationAsync(World.Copy(input), default); return 0; });
    public Task DelayAsync(TimeSpan delay) => Task.Delay(5);
    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;

    private static async Task<T> Retry<T>(Func<Task<T>> run)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                return World.Copy(await run());
            }
            catch (Exception) when (attempt < 3)
            {
            }
        }
    }
}

internal sealed class Development : IHostEnvironment
{
    public string EnvironmentName { get; set; } = Environments.Development;
    public string ApplicationName { get; set; } = "Soar.Responder";
    public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
    public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
}
