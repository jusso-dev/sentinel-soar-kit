using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Soar.Core.Approvals;
using Soar.Core.Cards;
using Soar.Core.Model;
using Soar.Core.Parsing;
using Soar.Core.Reporting;
using Soar.Core.Validation;
using Soar.Core.Workflow;
using Soar.Testing;

namespace Soar.Core.Tests.Workflow;

/// <summary>
/// The payload is text an attacker partly writes, and Microsoft changes its shape. Whatever arrives: the parser says no or
/// gives an incident, the run finishes and says so on the incident, cards and comments fit and carry no markup of the
/// sender's, and nothing is done to a target that isn't a valid one.
/// </summary>
public class DamagedPayloadTests
{
    private const string Lone = "@@lone@@";

    private static readonly Func<JsonNode?>[] Odd =
    [
        () => null, () => 0, () => -1, () => 1e300, () => true, () => "", () => " ", () => new JsonArray(), () => new JsonObject(),
        () => new JsonArray(null, 1, "x", new JsonObject()), () => new string('A', 40_000), () => "<script>alert(1)</script><img src=x onerror=alert(1)>",
        () => "{{user.name}} ${x} @{triggerBody()}", () => "a\u202eb\u200bc\u0000d\r\ne", () => Lone, () => "' or 1 eq 1", () => "a@b.c\" | take 1 //",
        () => "../../../me", () => Kit.BreakGlassUpn, () => Kit.BreakGlassId, () => Kit.GlobalAdminId, () => "2026-13-45T99:99:99Z", () => "𝕏 ünïcödé 日本 🔥",
        () => new string('é', 9_000), () => "https://evil.example/\"><b>", () => 9007199254740993, () => "[click](https://evil.example)",
    ];

    [Fact]
    public async Task Whatever_arrives_the_run_finishes_and_harms_nothing()
    {
        var problems = new List<string>();
        var parsed = 0;
        var names = Fixtures.Names.ToArray();
        var playbooks = PlaybookTypes.All.Order(StringComparer.Ordinal).ToArray();
        await Parallel.ForEachAsync(Enumerable.Range(0, Rounds), new ParallelOptions { MaxDegreeOfParallelism = 4 }, async (seed, _) =>
        {
            var random = new Random(seed);
            var name = names[random.Next(names.Length)];
            var json = Damage(Fixtures.Json(name), random);
            var playbook = playbooks[random.Next(playbooks.Length)];
            string? problem;
            try
            {
                if (!SentinelIncidentParser.TryParse(json, out var incident, out var error))
                {
                    problem = string.IsNullOrWhiteSpace(error) ? "refused without a reason" : null;
                }
                else
                {
                    Interlocked.Increment(ref parsed);
                    problem = await RunAsync(incident!, playbook).ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                problem = $"{ex.GetType().Name}: {ex.Message} {ex.StackTrace?.Split('\n').FirstOrDefault(l => l.Contains("Soar.", StringComparison.Ordinal))?.Trim()}";
            }

            if (problem is not null)
            {
                lock (problems)
                {
                    problems.Add($"seed {seed} {name} {playbook}: {problem}");
                }
            }
        });

        Assert.True(problems.Count == 0, $"{problems.Count} of {Rounds}:\n{string.Join('\n', problems.Take(25))}");
        Assert.True(parsed > Rounds / 3, $"Only {parsed} got past the parser.");
    }

    private static async Task<string?> RunAsync(IncidentContext incident, string playbook)
    {
        var kit = new Kit();
        // As Durable does: the incident goes through JSON on its way to every step.
        incident = JsonSerializer.Deserialize<IncidentContext>(JsonSerializer.Serialize(incident))!;
        var ops = new Operations(kit);
        await IncidentWorkflow.RunAsync(new WorkflowInput(incident, playbook, "corr"), "inst", ops).ConfigureAwait(false);

        foreach (var card in kit.Notifications.Posted.Select(p => p.Card).Concat(ops.Asked.Select(SoarCards.Approval)))
        {
            var text = card.ToJsonString(new JsonSerializerOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
            if (Encoding.UTF8.GetByteCount(text) > SoarCards.MaxCardBytes)
            {
                return $"a card of {text.Length} characters";
            }

            if (text.Contains("{{", StringComparison.Ordinal) || text.Contains('\u202e') || text.Contains('\u0000'))
            {
                return "a card with text that isn't neutralised";
            }
        }

        foreach (var comment in kit.Incidents.Comments.Select(c => c.Message))
        {
            if (comment.Length > IncidentCommentBuilder.MaxCommentLength || comment.Contains("<script", StringComparison.OrdinalIgnoreCase)
                || comment.Contains("<img", StringComparison.OrdinalIgnoreCase) || comment.Contains('\u202e'))
            {
                return $"a comment that's too long or has the sender's markup ({comment.Length} characters)";
            }
        }

        foreach (var target in kit.Identity.Calls.Select(c => c[(c.IndexOf(':', StringComparison.Ordinal) + 1)..]))
        {
            if (!EntityValidator.IsUserTarget(target) || target is Kit.BreakGlassId or Kit.GlobalAdminId || target.Equals(Kit.BreakGlassUpn, StringComparison.OrdinalIgnoreCase))
            {
                return $"acted on {target}";
            }
        }

        return kit.Defender.Calls.Where(c => !c.StartsWith("indicator", StringComparison.Ordinal)).FirstOrDefault(c => !EntityValidator.IsMachineId(c[(c.LastIndexOf(':') + 1)..])) is { } odd ? $"acted on {odd}" : null;
    }

    /// <summary>One to four values replaced, removed, doubled or repeated, and now and then a key that's there twice.</summary>
    private static string Damage(string json, Random random)
    {
        var root = JsonNode.Parse(json)!;
        for (var n = random.Next(1, 5); n > 0; n--)
        {
            var all = new List<JsonNode>();
            Walk(root, all);
            if (all.Count == 0)
            {
                break;
            }

            var victim = all[random.Next(all.Count)];
            var value = Odd[random.Next(Odd.Length)];
            switch (victim.Parent)
            {
                case JsonObject o when random.Next(6) == 0:
                    o.Remove(victim.GetPropertyName());
                    break;
                case JsonObject o:
                    o[victim.GetPropertyName()] = value();
                    break;
                case JsonArray a when random.Next(3) == 0:
                    for (var i = random.Next(1, 700); i > 0; i--)
                    {
                        a.Add(victim.DeepClone());
                    }

                    break;
                case JsonArray a:
                    a[victim.GetElementIndex()] = value();
                    break;
            }
        }

        var text = root.ToJsonString().Replace(Lone, @"x\ud800y", StringComparison.Ordinal);
        if (random.Next(12) == 0)
        {
            var at = text.IndexOf("\"properties\":", random.Next(text.Length), StringComparison.Ordinal);
            text = at < 0 ? text : text.Insert(at, "\"properties\":7,");
        }

        return random.Next(40) == 0 ? text[..random.Next(text.Length)] : text;
    }

    private static void Walk(JsonNode? node, List<JsonNode> into)
    {
        foreach (var child in node switch { JsonObject o => o.Select(p => p.Value), JsonArray a => a, _ => [] })
        {
            if (child is not null)
            {
                into.Add(child);
                Walk(child, into);
            }
        }
    }

    private const int Rounds = 1500;

    private sealed class Operations(Kit kit) : IWorkflowOperations
    {
        public List<ApprovalRequest> Asked { get; } = [];
        public Task<PlanResult> PlanAsync(WorkflowInput input) => kit.Workflow.PlanAsync(input, default);
        public Task<ActionResult> RunStepAsync(RunStepInput input) => kit.Workflow.RunStepAsync(input, default);
        public Task RequestApprovalAsync(ApprovalRequest request)
        {
            Asked.Add(request);
            return Task.CompletedTask;
        }

        public Task<ApprovalDecision?> WaitForApprovalAsync(TimeSpan timeout) => Task.FromResult<ApprovalDecision?>(new(true, Kit.ApproverUpn));
        public Task<ApprovalCheck> ValidateApprovalAsync(ValidateApprovalInput input) => kit.Approvals.ValidateAsync(input.Decision, input.Steps, default);
        public Task AuditNotRunAsync(WriteBackInput input) => kit.Workflow.AuditNotRunAsync(input, default);
        public Task WriteBackAsync(WriteBackInput input) => kit.Workflow.WriteBackAsync(input, default);
        public Task<IReadOnlyList<ActionResult?>> ConfirmAsync(ConfirmInput input) => kit.Workflow.ConfirmAsync(input, default);
        public Task WriteConfirmationAsync(WriteBackInput input) => kit.Workflow.WriteConfirmationAsync(input, default);
        public Task DelayAsync(TimeSpan delay) => Task.CompletedTask;
        public DateTimeOffset UtcNow => kit.Time.GetUtcNow();
    }
}
