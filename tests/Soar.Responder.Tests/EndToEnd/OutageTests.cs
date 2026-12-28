using System.Collections.Concurrent;
using System.Net;
using Soar.Core.Actions;
using Soar.Core.Model;
using Soar.Core.State;
using Soar.Testing;

namespace Soar.Responder.Tests.EndToEnd;

/// <summary>
/// One of Microsoft's services stops in the middle of a run and stays down: a sign-in that's refused from then on, or throttling
/// that outlasts every retry. End to end like <see cref="EndToEndTests"/>.
/// </summary>
public class OutageTests
{
    private const string Sentinel = "management.azure.com", Cards = "post.logic.example";

    public static TheoryData<string, string, HttpStatusCode> Outages()
    {
        var data = new TheoryData<string, string, HttpStatusCode>();
        foreach (var (fixture, playbook) in new[]
        {
            ("identity-high", PlaybookTypes.RespondUser), ("device-malware", PlaybookTypes.RespondDevice), ("phish-malicious", PlaybookTypes.RespondEmail),
            ("inbox-rule", PlaybookTypes.RespondInboxRule), ("oauth-consent-analytics", PlaybookTypes.RespondOAuthConsent), ("ioc-mixed", PlaybookTypes.RespondIoc),
        })
        {
            data.Add(fixture, playbook, HttpStatusCode.Unauthorized);
            data.Add(fixture, playbook, HttpStatusCode.TooManyRequests);
        }

        return data;
    }

    /// <summary>
    /// Nothing happens twice, whatever happened is reported and can be undone once the service is back, and if anything that
    /// should have been done wasn't, somebody hears of it wherever the kit can still reach them.
    /// </summary>
    [Theory]
    [MemberData(nameof(Outages))]
    public async Task A_service_can_go_down_at_any_moment(string fixture, string playbook, HttpStatusCode status)
    {
        Dictionary<string, int> calls;
        using (var world = new World(Trouble.None))
        {
            await world.RunAsync(fixture, playbook);
            calls = new(world.Microsoft.CallsTo);
        }

        var wrong = new ConcurrentQueue<string>();
        var cases = calls.SelectMany(c => Enumerable.Range(1, c.Value).Select(from => (host: c.Key, from))).ToList();
        Assert.InRange(cases.Count, 8, 200);
        await Parallel.ForEachAsync(cases, new ParallelOptions { MaxDegreeOfParallelism = 4 }, async (c, _) =>
        {
            using var world = new World(Trouble.None);
            var microsoft = world.Microsoft;
            microsoft.Down = (c.host, c.from, status);
            await world.PostAsync(fixture, playbook);
            Run? run = null;
            try
            {
                run = Assert.Single(await world.FinishedAsync());
            }
            catch (Exception ex) when (ex is not Xunit.Sdk.XunitException)
            {
                // Planning, or the comment, couldn't be done after every try. The run counts as failed.
            }

            var outcomes = run?.Outcomes ?? [];
            void Check(bool ok, string what)
            {
                if (!ok)
                {
                    wrong.Enqueue($"{what}: {c.host} down from call {c.from} ({microsoft.Failed}). Changes: {string.Join("; ", microsoft.Changes)}. Cards: {microsoft.Cards.Count}. "
                        + $"Outcomes: {(run is null ? "run failed" : string.Join("; ", outcomes.Select(o => $"{o.Step.ActionName}={o.Result.Status} {o.Result.ErrorCode} {o.Result.Message}")))}");
                }
            }

            Check(microsoft.Changes.Distinct().Count() == microsoft.Changes.Count, "Twice");
            Check(run is null || outcomes.Count(o => o.Result.Status == ActionStatus.Succeeded) == microsoft.Changes.Count, "Not reported");
            Check(c.host == Sentinel || run is null || !microsoft.Comments.IsEmpty, "No comment");
            // A run fails when it can't work out what to do, or can't write a comment. If the first one is there, it says what was done.
            var missed = (run is null && microsoft.Comments.IsEmpty) || outcomes.Any(o => !ActionNames.NotAResponse.Contains(o.Step.ActionName) && (o.Result.Status == ActionStatus.Failed || o.Result.ErrorCode is GuardCodes.GuardError or GuardCodes.TimedOut));
            Check(c.host == Cards || !missed || !microsoft.Cards.IsEmpty, "Nobody told");

            // Back up again. Undo finishes the job.
            microsoft.Down = null;
            var done = microsoft.Changes.ToList();
            var undo = run is null ? null : await world.UndoAsync(fixture);
            var back = microsoft.Changes.Count - done.Count;
            Check(run is null || back == done.Count(d => World.IsUndoable(d) && !d.Contains("preston", StringComparison.Ordinal)),
                $"Undo did {string.Join("; ", microsoft.Changes.Skip(done.Count))} ({string.Join("; ", undo?.Outcomes.Select(o => $"{o.Step.ActionName}={o.Result.Status} {o.Result.Message}") ?? [])})");
        });
        Assert.True(wrong.IsEmpty, $"{wrong.Count} wrong:\n{string.Join('\n', wrong.Take(12))}");
    }
}
