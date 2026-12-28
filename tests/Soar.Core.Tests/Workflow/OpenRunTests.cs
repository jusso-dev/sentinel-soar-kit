using System.Text.Json;
using Soar.Core.Approvals;
using Soar.Core.Decisions;
using Soar.Core.Model;
using Soar.Core.Workflow;
using Soar.Testing;

namespace Soar.Core.Tests.Workflow;

/// <summary>
/// An update can arrive while an approval is open, hours into a run. Durable then plays the run back through the new code,
/// answering from what it stored. Code that asks for something else, or in another order, ends every such run with an error,
/// or gives one step the result of another, and nobody is told. The files in <c>tests/fixtures/runs</c> are recorded runs, and
/// this plays them back the same way.
///
/// If this fails, open approvals wouldn't survive the update. Move the new call to after everything that was there before, or
/// make it depend on something only new runs have. Never record a file again to make it pass: clients have runs like the old
/// one. Add a new file for a new kind of run, with <c>SOAR_RECORD_RUNS=1</c>, which only writes files that don't exist.
/// </summary>
public class OpenRunTests
{
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };
    private static readonly ApprovalDecision Yes = new(true, Kit.ApproverUpn);
    private static readonly ApprovalDecision Outsider = new(true, Kit.BobUpn);

    private static readonly Dictionary<string, (string Fixture, string Playbook, ApprovalDecision?[] Answers)> Runs = new()
    {
        ["user-approved"] = ("identity-high", PlaybookTypes.RespondUser, [Yes]),
        ["user-nobody-answered"] = ("identity-high", PlaybookTypes.RespondUser, [null]),
        ["user-outsider-first"] = ("identity-high", PlaybookTypes.RespondUser, [Outsider, Yes]),
        ["user-card-not-posted"] = ("identity-high", PlaybookTypes.RespondUser, [new(false, "") { NotPosted = true }]),
        ["device-approved"] = ("device-malware", PlaybookTypes.RespondDevice, [Yes]),
        ["email-approved"] = ("phish-user-reported", PlaybookTypes.RespondEmail, [Yes]),
        ["notify"] = ("identity-high", PlaybookTypes.Notify, []),
    };

    public static TheoryData<string> Names() => [.. Runs.Keys];

    private sealed record Call(string Name, string? What, string? Answer, DateTimeOffset Now);

    [Theory]
    [MemberData(nameof(Names))]
    public async Task A_run_that_was_waiting_carries_on_after_an_update(string name)
    {
        var (fixture, playbook, answers) = Runs[name];
        var input = new WorkflowInput(Fixtures.Incident(fixture), playbook, "corr") { InstanceId = "inst" };
        var file = Path.Combine(AppContext.BaseDirectory, "fixtures", "runs", $"{name}.json");
        if (Environment.GetEnvironmentVariable("SOAR_RECORD_RUNS") == "1" && !File.Exists(file))
        {
            var recorder = new Recorder(new Kit(), new(answers));
            await IncidentWorkflow.RunAsync(input, "inst", recorder);
            var folder = Path.Combine(Environment.GetEnvironmentVariable("SOAR_REPO")!, "tests", "fixtures", "runs");
            Directory.CreateDirectory(folder);
            await File.WriteAllTextAsync(Path.Combine(folder, $"{name}.json"), JsonSerializer.Serialize(recorder.Calls, Indented) + "\n");
            return;
        }

        var stored = JsonSerializer.Deserialize<List<Call>>(await File.ReadAllTextAsync(file))!;
        var player = new Player(stored);
        await IncidentWorkflow.RunAsync(input, "inst", player);
        Assert.Equal(stored.Count, player.Position);
    }

    private abstract class Operations : IWorkflowOperations
    {
        protected abstract Task<T> CallAsync<T>(string name, string? what, Func<Task<T>> really);
        protected Kit Kit { get; init; } = new();
        protected Queue<ApprovalDecision?> Answers { get; init; } = [];
        public abstract DateTimeOffset UtcNow { get; }

        private Task DoAsync(string name, string? what, Func<Task> really) => CallAsync(name, what, async () =>
        {
            await really();
            return true;
        });

        private static string Of(IEnumerable<PlannedStep> steps) => string.Join(", ", steps.Select(s => $"{s.ActionName} {s.TargetId}"));

        public Task<PlanResult> PlanAsync(WorkflowInput input) => CallAsync("Plan", null, () => Kit.Workflow.PlanAsync(input, default));
        public Task<ActionResult> RunStepAsync(RunStepInput input) => CallAsync("RunStep", Of([input.Step]), () => Kit.Workflow.RunStepAsync(input, default));
        public Task RequestApprovalAsync(ApprovalRequest request) => DoAsync("RequestApproval", $"{request.CardId}: {Of(request.Steps)}", () => Kit.Workflow.RequestApprovalAsync(request, default));
        public Task<ApprovalDecision?> WaitForApprovalAsync(TimeSpan timeout) => CallAsync("WaitForApproval", null, () => Task.FromResult(Answers.Dequeue()));
        public Task<ApprovalCheck> ValidateApprovalAsync(ValidateApprovalInput input) => CallAsync("ValidateApproval", Of(input.Steps), () => Kit.Approvals.ValidateAsync(input.Decision, input.Steps, default));
        public Task AuditNotRunAsync(WriteBackInput input) => DoAsync("AuditNotRun", null, () => Kit.Workflow.AuditNotRunAsync(input, default));
        public Task WriteBackAsync(WriteBackInput input) => DoAsync("WriteBack", null, () => Kit.Workflow.WriteBackAsync(input, default));
        public Task<IReadOnlyList<ActionResult?>> ConfirmAsync(ConfirmInput input) => CallAsync("Confirm", null, () => Kit.Workflow.ConfirmAsync(input, default));
        public Task WriteConfirmationAsync(WriteBackInput input) => DoAsync("WriteConfirmation", null, () => Kit.Workflow.WriteConfirmationAsync(input, default));
        public Task DelayAsync(TimeSpan delay) => DoAsync("Delay", delay.ToString("c"), () =>
        {
            Kit.Time.Advance(delay);
            return Task.CompletedTask;
        });
    }

    private sealed class Recorder : Operations
    {
        public Recorder(Kit kit, Queue<ApprovalDecision?> answers) => (Kit, Answers) = (kit, answers);
        public List<Call> Calls { get; } = [];
        public override DateTimeOffset UtcNow => Kit.Time.GetUtcNow();

        protected override async Task<T> CallAsync<T>(string name, string? what, Func<Task<T>> really)
        {
            var answer = JsonSerializer.Serialize(await really());
            Calls.Add(new(name, what, answer, UtcNow));
            return JsonSerializer.Deserialize<T>(answer)!;
        }
    }

    private sealed class Player(List<Call> stored) : Operations
    {
        public int Position { get; private set; }
        public override DateTimeOffset UtcNow => stored[Math.Max(0, Position - 1)].Now;

        protected override Task<T> CallAsync<T>(string name, string? what, Func<Task<T>> really)
        {
            var now = $"{name} {what}".Trim();
            Assert.True(Position < stored.Count, $"The run had ended here, and this code goes on with: {now}");
            var then = stored[Position++];
            Assert.Equal($"{Position}. {then.Name} {then.What}".Trim(), $"{Position}. {now}");
            return Task.FromResult(JsonSerializer.Deserialize<T>(then.Answer!)!);
        }
    }
}
